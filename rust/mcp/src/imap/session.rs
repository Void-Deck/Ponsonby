// SPDX-License-Identifier: AGPL-3.0-only

mod idle;

use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream},
    os::unix::net::UnixStream,
    sync::Arc,
    time::{Duration, Instant},
};

use imap_codec::{
    ResponseCodec,
    decode::Decoder,
    fragmentizer::{FragmentInfo, Fragmentizer, LineEnding},
};
use imap_next::{
    Interrupt, Io, State,
    client::{Client, Event, Options},
    imap_types::{
        command::{Command, CommandBody},
        core::Tag,
        fetch::{MacroOrMessageDataItemNames, MessageDataItemName, Section},
        response::{Capability, Code, Data, GreetingKind, Response, Status, StatusKind},
    },
};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned, pki_types::ServerName};
use tracing::dispatcher::{Dispatch, with_default};

use crate::{
    mail_read::{MAX_ENCODED_BYTES, MessageUnavailable},
    request_budget,
};

use super::LoginFailure;

const SESSION_TIMEOUT: Duration = Duration::from_secs(15);
const IO_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_RECEIVED_WIRE_BYTES: usize = 1024 * 1024;
const MAX_FRAME_BYTES: u32 = 96 * 1024;
const MAX_METADATA_LITERAL_BYTES: u32 = 8193;
const MAX_BODY_LITERAL_BYTES: u32 = MAX_ENCODED_BYTES as u32 + 1;
const MAX_COMMAND_EVENTS: usize = 128;
const MAX_FOLDER_LIST_ROWS: usize = 128;
const MAX_FOLDER_LIST_BYTES: usize = 64 * 1024;
const MAX_CREDENTIAL_BYTES: usize = 4096;

pub(super) struct Session {
    stream: StreamOwned<ClientConnection, BoundedSocket>,
    client: Client,
    inbound: Fragmentizer,
    last_tag: u32,
    require_clean_selection: bool,
}

pub(super) enum Reply {
    Data(Data<'static>),
    Untagged(Option<Code<'static>>),
    Complete(Option<Code<'static>>),
}

impl From<MessageUnavailable> for LoginFailure {
    fn from(_: MessageUnavailable) -> Self {
        Self::Unavailable
    }
}

impl Session {
    pub(super) fn login(
        address: SocketAddr,
        server_name: &str,
        roots: &RootCertStore,
        username: &str,
        password: &str,
    ) -> Result<Self, LoginFailure> {
        Self::login_tcp_before(
            address,
            server_name,
            roots,
            username,
            password,
            Instant::now() + SESSION_TIMEOUT,
        )
    }

    pub(super) fn login_before(
        address: SocketAddr,
        server_name: &str,
        roots: &RootCertStore,
        username: &str,
        password: &str,
        deadline: Instant,
    ) -> Result<Self, MessageUnavailable> {
        Self::login_tcp_before(address, server_name, roots, username, password, deadline)
            .map_err(|_| MessageUnavailable)
    }

    fn login_tcp_before(
        address: SocketAddr,
        server_name: &str,
        roots: &RootCertStore,
        username: &str,
        password: &str,
        deadline: Instant,
    ) -> Result<Self, LoginFailure> {
        Self::authenticate(server_name, roots, username, password, deadline, || {
            let deadline = request_budget::before(deadline).ok_or(io::ErrorKind::TimedOut)?;
            let remaining = remaining_socket_time(deadline, IO_TIMEOUT)?;
            TcpStream::connect_timeout(&address, remaining).map(Transport::Tcp)
        })
    }

    // Upgrade checks use the operator's private relay directly. They need no
    // local TCP port and must never select a folder or disclose a message.
    pub(super) fn verify_login(
        socket: UnixStream,
        server_name: &str,
        roots: &RootCertStore,
        username: &str,
        password: &str,
        deadline: Instant,
    ) -> Result<(), MessageUnavailable> {
        Self::authenticate(server_name, roots, username, password, deadline, || {
            Ok(Transport::Relay(socket))
        })
        .map(drop)
        .map_err(|_| MessageUnavailable)
    }

    fn authenticate(
        server_name: &str,
        roots: &RootCertStore,
        username: &str,
        password: &str,
        deadline: Instant,
        connect: impl FnOnce() -> io::Result<Transport>,
    ) -> Result<Self, LoginFailure> {
        for credential in [username, password] {
            if credential.is_empty() || credential.len() > MAX_CREDENTIAL_BYTES {
                return Err(LoginFailure::Unavailable);
            }
        }
        let login = CommandBody::login(username.to_owned(), password.to_owned())
            .map_err(|_| LoginFailure::Unavailable)?;
        let server_name =
            ServerName::try_from(server_name.to_owned()).map_err(|_| LoginFailure::Unavailable)?;
        if roots.is_empty() {
            return Err(LoginFailure::Unavailable);
        }
        // Select this provider explicitly even if a caller installed another global provider.
        // The ring deprecation concerns post-quantum algorithms.
        #[expect(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| LoginFailure::Unavailable)?
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        let connection = ClientConnection::new(Arc::new(config), server_name)
            .map_err(|_| LoginFailure::Unavailable)?;
        let socket = connect().map_err(|_| LoginFailure::Unavailable)?;
        let socket = BoundedSocket {
            socket,
            deadline,
            remaining: MAX_RECEIVED_WIRE_BYTES,
            settling_mutation: false,
            idle_read_until: None,
        };
        let mut options = Options::default();
        options.max_response_size = MAX_FRAME_BYTES;
        let mut session = Self {
            stream: StreamOwned::new(connection, socket),
            client: Client::new(options),
            inbound: Fragmentizer::new(MAX_FRAME_BYTES),
            last_tag: 0,
            require_clean_selection: false,
        };
        let mut literal_limit = MAX_METADATA_LITERAL_BYTES;
        let Event::GreetingReceived { greeting } = session.next_event(&mut literal_limit, None)?
        else {
            return Err(LoginFailure::Unavailable);
        };
        // PREAUTH cannot attest the dedicated account supplied by the caller.
        if greeting.kind != GreetingKind::Ok {
            return Err(LoginFailure::Unavailable);
        }
        let capabilities = match greeting.code {
            Some(Code::Capability(capabilities)) => capabilities,
            _ => session.capabilities()?,
        };
        if capabilities.as_ref().contains(&Capability::LoginDisabled) {
            return Err(LoginFailure::Unavailable);
        }
        session.exchange(
            response_literal_limit(&login),
            login,
            None,
            |reply| match reply {
                Reply::Untagged(None | Some(Code::Capability(_)))
                | Reply::Complete(None | Some(Code::Capability(_))) => Ok(()),
                _ => Err(MessageUnavailable),
            },
        )?;
        Ok(session)
    }

    pub(super) fn capabilities(
        &mut self,
    ) -> Result<imap_next::imap_types::core::Vec1<Capability<'static>>, MessageUnavailable> {
        let mut capabilities = None;
        self.command(CommandBody::Capability, |reply| match reply {
            Reply::Data(Data::Capability(list)) if capabilities.is_none() => {
                capabilities = Some(list);
                Ok(())
            }
            Reply::Untagged(None) | Reply::Complete(None) => Ok(()),
            _ => Err(MessageUnavailable),
        })?;
        capabilities.ok_or(MessageUnavailable)
    }

    pub(super) fn command(
        &mut self,
        body: CommandBody<'static>,
        on_reply: impl FnMut(Reply) -> Result<(), MessageUnavailable>,
    ) -> Result<(), MessageUnavailable> {
        self.exchange(response_literal_limit(&body), body, None, on_reply)
            .map_err(|_| MessageUnavailable)
    }

    /// Notification commands never accept message literals.
    pub(super) fn notification_command(
        &mut self,
        body: CommandBody<'static>,
        on_reply: impl FnMut(Reply) -> Result<(), MessageUnavailable>,
    ) -> Result<(), MessageUnavailable> {
        self.exchange(0, body, None, on_reply)
            .map_err(|_| MessageUnavailable)
    }

    pub(super) fn authorized_append(
        &mut self,
        body: CommandBody<'static>,
        authority: &dyn super::AppendAuthority,
        on_reply: impl FnMut(Reply) -> Result<(), MessageUnavailable>,
    ) -> Result<(), MessageUnavailable> {
        if !matches!(body, CommandBody::Append { .. }) {
            return Err(MessageUnavailable);
        }
        // Allow one bounded literal plus framing and TLS record overhead.
        self.stream
            .conn
            .set_buffer_limit(Some(crate::outbox::MAX_MESSAGE_BYTES + 16384));
        self.exchange(MAX_METADATA_LITERAL_BYTES, body, Some(authority), on_reply)
            .map_err(|_| MessageUnavailable)
    }

    pub(super) fn guard_private_selection(&mut self) {
        self.require_clean_selection = true;
    }

    pub(super) fn settle_store(&mut self) -> Result<(), MessageUnavailable> {
        self.stream.sock.timeout().map_err(|_| MessageUnavailable)?;
        self.stream.sock.settling_mutation = true;
        Ok(())
    }

    /// The locked client does not support the private-folder metadata
    /// commands. Reuse the same TLS connection and bounded response framer.
    pub(super) fn folder_metadata<T>(
        &mut self,
        command: &str,
        parse: impl FnOnce(&[u8]) -> Result<T, MessageUnavailable>,
    ) -> Result<T, MessageUnavailable> {
        let tag = self.send_folder_metadata_command(command)?;
        let mut literal_limit = MAX_METADATA_LITERAL_BYTES;
        self.read_frame(&mut literal_limit)?;
        let metadata = parse(self.inbound.message_bytes())?;
        self.read_frame(&mut literal_limit)?;
        is_folder_metadata_completion(self.inbound.message_bytes(), &tag)
            .then_some(metadata)
            .ok_or(MessageUnavailable)
    }

    pub(super) fn folder_listing(
        &mut self,
        command: &str,
        mut on_entry: impl FnMut(&[u8]) -> Result<(), MessageUnavailable>,
    ) -> Result<(), MessageUnavailable> {
        let tag = self.send_folder_metadata_command(command)?;
        let mut remaining = MAX_FOLDER_LIST_BYTES;
        let mut literal_limit = MAX_METADATA_LITERAL_BYTES;
        for rows in 0..=MAX_FOLDER_LIST_ROWS {
            self.stream.sock.timeout().map_err(|_| MessageUnavailable)?;
            self.read_frame(&mut literal_limit)?;
            let frame = self.inbound.message_bytes();
            remaining = remaining
                .checked_sub(frame.len())
                .ok_or(MessageUnavailable)?;
            if !frame.starts_with(b"* ") {
                if is_folder_metadata_completion(frame, &tag) {
                    self.stream.sock.timeout().map_err(|_| MessageUnavailable)?;
                    return self.require_no_pending_response();
                }
                return Err(MessageUnavailable);
            }
            if rows == MAX_FOLDER_LIST_ROWS {
                return Err(MessageUnavailable);
            }
            on_entry(frame)?;
        }
        Err(MessageUnavailable)
    }

    fn send_folder_metadata_command(
        &mut self,
        command: &str,
    ) -> Result<String, MessageUnavailable> {
        self.require_no_pending_response()?;
        self.last_tag = self.last_tag.checked_add(1).ok_or(MessageUnavailable)?;
        let tag = format!("P{}", self.last_tag);
        write!(self.stream, "{tag} {command}\r\n").map_err(|_| MessageUnavailable)?;
        self.stream.flush().map_err(|_| MessageUnavailable)?;
        Ok(tag)
    }

    /// Call after a tagged completion or a literal continuation on a dedicated connection.
    /// imap-next can send a new command before consuming queued input.
    /// A trailing response (even a partial one) could retire the selection.
    pub(super) fn require_no_pending_response(&mut self) -> Result<(), MessageUnavailable> {
        // A previous guard may already have advanced to a fresh parser.
        // A parser with partial bytes is never safe for a new command.
        if !self.inbound.is_message_complete() && !self.inbound.message_bytes().is_empty() {
            return Err(MessageUnavailable);
        }
        if self.inbound.progress().is_some() || !self.inbound.message_bytes().is_empty() {
            return Err(MessageUnavailable);
        }
        // Check the TLS plaintext buffer without reading from the network.
        match self.stream.conn.reader().into_first_chunk() {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(()),
            _ => Err(MessageUnavailable),
        }
    }

    pub(super) fn listing_fetch(
        &mut self,
        body: CommandBody<'static>,
        on_reply: impl FnMut(Reply) -> Result<(), MessageUnavailable>,
    ) -> Result<(), MessageUnavailable> {
        // Listing admits one bounded header literal per UID for either
        // display or preview. Full reads keep their smaller metadata cap.
        let limit = match &body {
            CommandBody::Fetch {
                uid: true,
                macro_or_item_names: MacroOrMessageDataItemNames::MessageDataItemNames(items),
                ..
            } if matches!(
                items.last(),
                Some(MessageDataItemName::BodyExt {
                    section: Some(Section::HeaderFields(None, _)),
                    partial: None,
                    peek: true
                })
            ) =>
            {
                MAX_BODY_LITERAL_BYTES
            }
            _ => response_literal_limit(&body),
        };
        self.exchange(limit, body, None, on_reply)
            .map_err(|_| MessageUnavailable)
    }

    fn exchange(
        &mut self,
        command_literal_limit: u32,
        body: CommandBody<'static>,
        append: Option<&dyn super::AppendAuthority>,
        mut on_reply: impl FnMut(Reply) -> Result<(), MessageUnavailable>,
    ) -> Result<(), LoginFailure> {
        if self.require_clean_selection {
            self.require_no_pending_response()?;
        }
        let tag = self.next_tag()?;
        let is_login = matches!(body, CommandBody::Login { .. });
        let handle = self.client.enqueue_command(Command {
            tag: tag.clone(),
            body,
        });
        let mut sent = false;
        let mut literal_limit = if command_literal_limit == 0 {
            0
        } else {
            MAX_METADATA_LITERAL_BYTES
        };
        for _ in 0..MAX_COMMAND_EVENTS {
            match self.next_event(&mut literal_limit, append)? {
                Event::CommandSent {
                    handle: observed, ..
                } if observed == handle && !sent => {
                    sent = true;
                    literal_limit = command_literal_limit;
                }
                Event::StatusReceived {
                    status: Status::Tagged(status),
                } if sent && status.tag == tag => {
                    let code = status.body.code;
                    // The codec parses the bracketed code separately from the response text.
                    let is_authentication_failure = matches!(
                        code.as_ref(),
                        Some(Code::Other(code))
                            if code.inner().eq_ignore_ascii_case(b"AUTHENTICATIONFAILED")
                    );
                    return match status.body.kind {
                        StatusKind::Ok => {
                            on_reply(Reply::Complete(code)).map_err(LoginFailure::from)
                        }
                        StatusKind::No if is_login && is_authentication_failure => {
                            Err(LoginFailure::Rejected)
                        }
                        StatusKind::No | StatusKind::Bad => Err(LoginFailure::Unavailable),
                    };
                }
                Event::StatusReceived {
                    status: Status::Untagged(status),
                } if status.kind == StatusKind::Ok => {
                    on_reply(Reply::Untagged(status.code))?;
                }
                Event::DataReceived { data } if sent => {
                    on_reply(Reply::Data(data))?;
                    // Each accepted FETCH row starts a fresh literal budget.
                    literal_limit = command_literal_limit;
                }
                _ => return Err(LoginFailure::Unavailable),
            }
        }
        Err(LoginFailure::Unavailable)
    }

    fn next_tag(&mut self) -> Result<Tag<'static>, MessageUnavailable> {
        self.last_tag = self.last_tag.checked_add(1).ok_or(MessageUnavailable)?;
        Tag::try_from(format!("P{}", self.last_tag)).map_err(|_| MessageUnavailable)
    }

    fn next_event(
        &mut self,
        literal_limit: &mut u32,
        append: Option<&dyn super::AppendAuthority>,
    ) -> Result<Event, MessageUnavailable> {
        self.next_event_before(literal_limit, append, None)?
            .ok_or(MessageUnavailable)
    }

    fn next_event_before(
        &mut self,
        literal_limit: &mut u32,
        append: Option<&dyn super::AppendAuthority>,
        idle_read_until: Option<Instant>,
    ) -> Result<Option<Event>, MessageUnavailable> {
        // Upstream traces raw command and response fragments.
        with_default(&Dispatch::none(), || {
            loop {
                self.stream.sock.timeout().map_err(|_| MessageUnavailable)?;
                match self.client.next() {
                    Ok(event) => return Ok(Some(event)),
                    Err(Interrupt::Io(Io::Output(bytes))) => {
                        if let Some(authority) = append {
                            // The client may prioritize the literal over additional
                            // input already buffered behind the continuation.
                            authority
                                .enqueue(Box::new(|| {
                                    self.require_no_pending_response().ok()?;
                                    // The grant lock may have outlived the request.
                                    self.stream.sock.timeout().ok()?;
                                    if let super::AppendOutput::Mutation = authority.begin_output()
                                    {
                                        self.stream.sock.settling_mutation = true;
                                    }
                                    self.stream.conn.writer().write_all(&bytes).ok()
                                }))
                                .ok_or(MessageUnavailable)?;
                        } else {
                            self.stream
                                .write_all(&bytes)
                                .map_err(|_| MessageUnavailable)?;
                        }
                        self.stream.flush().map_err(|_| MessageUnavailable)?;
                    }
                    Err(Interrupt::Io(Io::NeedMoreInput)) => {
                        if !self.read_frame_before(literal_limit, idle_read_until)? {
                            return Ok(None);
                        }
                        self.client.enqueue_input(self.inbound.message_bytes());
                    }
                    Err(Interrupt::Error(_)) => return Err(MessageUnavailable),
                }
            }
        })
    }

    fn read_frame(&mut self, literal_limit: &mut u32) -> Result<(), MessageUnavailable> {
        self.read_frame_before(literal_limit, None).map(|_| ())
    }

    fn read_frame_before(
        &mut self,
        literal_limit: &mut u32,
        idle_read_until: Option<Instant>,
    ) -> Result<bool, MessageUnavailable> {
        let mut body_structure = None;
        loop {
            let fragment = self.inbound.progress();
            if self.inbound.is_max_message_size_exceeded() {
                return Err(MessageUnavailable);
            }
            match fragment {
                Some(
                    line @ FragmentInfo::Line {
                        start,
                        end,
                        ending,
                        announcement,
                    },
                ) => {
                    if ending != LineEnding::CrLf {
                        return Err(MessageUnavailable);
                    }
                    let bytes = self.inbound.fragment_bytes(line);
                    if start == 0 {
                        if let Some(attributes) = fetch_attributes(bytes) {
                            let mut syntax = BodyStructureSyntax::default();
                            syntax.check_line(attributes)?;
                            body_structure = Some(syntax);
                        }
                    } else if let Some(syntax) = &mut body_structure {
                        syntax.check_line(bytes)?;
                    }
                    let Some(literal) = announcement else {
                        return Ok(true);
                    };
                    let projected_size = end.saturating_add(literal.length as usize);
                    if *literal_limit == 0
                        || literal.length > *literal_limit
                        || projected_size > MAX_FRAME_BYTES as usize
                    {
                        return Err(MessageUnavailable);
                    }
                    if literal.length > MAX_METADATA_LITERAL_BYTES {
                        *literal_limit = MAX_METADATA_LITERAL_BYTES;
                    }
                }
                Some(FragmentInfo::Literal { .. }) => {}
                None => {
                    self.stream.sock.timeout().map_err(|_| MessageUnavailable)?;
                    let mut chunk = [0; 4096];
                    self.stream.sock.idle_read_until = idle_read_until;
                    let read = self.stream.read(&mut chunk);
                    self.stream.sock.idle_read_until = None;
                    let length = match read {
                        Ok(length) => length,
                        Err(error)
                            if idle_read_until.is_some()
                                && matches!(
                                    error.kind(),
                                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                                ) =>
                        {
                            // A frame may complete while DONE is in flight. The framer
                            // keeps any partial bytes, and IDLE allows no literals.
                            return Ok(false);
                        }
                        Err(_) => return Err(MessageUnavailable),
                    };
                    if length == 0 {
                        return Err(MessageUnavailable);
                    }
                    self.inbound.enqueue_bytes(&chunk[..length]);
                }
            }
        }
    }
}

fn is_folder_metadata_completion(frame: &[u8], tag: &str) -> bool {
    matches!(
        ResponseCodec::new().decode(frame),
        Ok(([], Response::Status(Status::Tagged(reply))))
            if reply.tag.as_ref() == tag
                && reply.body.kind == StatusKind::Ok
                && reply.body.code.is_none()
    )
}

fn response_literal_limit(command: &CommandBody<'_>) -> u32 {
    let CommandBody::Fetch {
        uid: true,
        macro_or_item_names: MacroOrMessageDataItemNames::MessageDataItemNames(items),
        ..
    } = command
    else {
        return MAX_METADATA_LITERAL_BYTES;
    };
    use MessageDataItemName::{BodyExt, Flags, Rfc822Size, Uid};
    match items.as_slice() {
        [
            Uid,
            BodyExt {
                section: Some(Section::HeaderFields(None, _)),
                partial: Some((0, count)),
                peek: true,
            },
        ] => count
            .get()
            .min(crate::outbox::MAX_ORIGINAL_HEADERS as u32 + 1),
        [
            Uid,
            BodyExt {
                section: Some(Section::Part(_) | Section::Text(None)),
                partial: Some((0, count)),
                peek: true,
            },
        ] => count.get().min(MAX_BODY_LITERAL_BYTES),
        [
            Uid,
            Flags,
            Rfc822Size,
            BodyExt {
                section: Some(Section::HeaderFields(None, _)),
                partial: None,
                peek: true,
            },
        ] => crate::outbox::MAX_MESSAGE_BYTES as u32,
        [
            Uid,
            Flags,
            BodyExt {
                section: Some(Section::Text(None)),
                partial: Some((0, count)),
                peek: true,
            },
        ] => count.get().min(crate::outbox::MAX_MESSAGE_BYTES as u32),
        _ => MAX_METADATA_LITERAL_BYTES,
    }
}

fn fetch_attributes(line: &[u8]) -> Option<&[u8]> {
    let mut fields = line.strip_prefix(b"* ")?.splitn(2, |&byte| byte == b' ');
    let sequence = fields.next()?;
    if sequence.is_empty() || !sequence.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let (verb, attributes) = fields.next()?.split_at_checked(b"FETCH ".len())?;
    (verb.eq_ignore_ascii_case(b"FETCH ") && attributes.starts_with(b"(")).then_some(attributes)
}

#[derive(Default)]
struct BodyStructureSyntax {
    depth: usize,
    inside_structure: bool,
}

impl BodyStructureSyntax {
    // imap-codec's enabled quirks turn a negative octet count into zero. Check
    // lexical tokens before decoding, using only the upstream framer's line fragments.
    fn check_line(&mut self, mut line: &[u8]) -> Result<(), MessageUnavailable> {
        while let Some((&byte, rest)) = line.split_first() {
            line = match byte {
                b'(' => {
                    self.depth += 1;
                    rest
                }
                b')' => {
                    if self.depth == 2 {
                        self.inside_structure = false;
                    }
                    self.depth = self.depth.saturating_sub(1);
                    rest
                }
                b'"' => after_quoted_string(rest),
                b' ' | b'\r' | b'\n' => rest,
                _ => {
                    let length = rest
                        .iter()
                        .position(|&byte| b" ()\"\r\n".contains(&byte))
                        .map_or(line.len(), |index| index + 1);
                    let (token, suffix) = line.split_at(length);
                    if self.depth == 1
                        && token.eq_ignore_ascii_case(b"BODYSTRUCTURE")
                        && suffix.starts_with(b" (")
                    {
                        self.inside_structure = true;
                    }
                    if self.inside_structure
                        && let Some(digits) = token.strip_prefix(b"-")
                        && !digits.is_empty()
                        && digits.iter().all(u8::is_ascii_digit)
                    {
                        return Err(MessageUnavailable);
                    }
                    suffix
                }
            };
        }
        Ok(())
    }
}

fn after_quoted_string(input: &[u8]) -> &[u8] {
    let mut bytes = input.iter();
    while let Some(&byte) = bytes.next() {
        match byte {
            b'\\' => {
                bytes.next();
            }
            b'"' => break,
            _ => {}
        }
    }
    bytes.as_slice()
}

enum Transport {
    Tcp(TcpStream),
    Relay(UnixStream),
}

struct BoundedSocket {
    socket: Transport,
    deadline: Instant,
    remaining: usize,
    settling_mutation: bool,
    idle_read_until: Option<Instant>,
}

impl BoundedSocket {
    fn timeout(&self) -> io::Result<Duration> {
        remaining_socket_time(self.deadline()?, IO_TIMEOUT)
    }

    fn deadline(&self) -> io::Result<Instant> {
        if self.settling_mutation {
            Ok(self.deadline)
        } else {
            request_budget::before(self.deadline).ok_or(io::ErrorKind::TimedOut.into())
        }
    }
}

fn remaining_socket_time(deadline: Instant, limit: Duration) -> io::Result<Duration> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(remaining.min(limit))
}

impl Read for BoundedSocket {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let timeout = match self.idle_read_until {
            Some(until) => remaining_socket_time(self.deadline()?.min(until), idle::WAIT_LIMIT)?,
            None => self.timeout()?,
        };
        let deadline = Some(timeout);
        let limit = self.remaining.min(output.len());
        let input: &mut dyn Read = match &mut self.socket {
            Transport::Tcp(stream) => {
                stream.set_read_timeout(deadline)?;
                stream
            }
            Transport::Relay(stream) => {
                stream.set_read_timeout(deadline)?;
                stream
            }
        };
        let length = input.read(&mut output[..limit])?;
        self.remaining -= length;
        Ok(length)
    }
}

impl Write for BoundedSocket {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        let deadline = Some(self.timeout()?);
        let output: &mut dyn Write = match &mut self.socket {
            Transport::Tcp(stream) => {
                stream.set_write_timeout(deadline)?;
                stream
            }
            Transport::Relay(stream) => {
                stream.set_write_timeout(deadline)?;
                stream
            }
        };
        output.write(input)
    }

    fn flush(&mut self) -> io::Result<()> {
        match &mut self.socket {
            Transport::Tcp(stream) => stream.flush(),
            Transport::Relay(stream) => stream.flush(),
        }
    }
}
